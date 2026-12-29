"""R-032 / D-055: keep VPS operations and historical qualifications manual."""

import re
import unittest
from pathlib import Path

import yaml


WORKFLOWS = Path(__file__).resolve().parents[1] / ".github" / "workflows"
INVENTORY = WORKFLOWS.parents[1] / "docs" / "OUF_HISTORICAL_WORKFLOWS_MANUAL_ONLY.md"
HISTORICAL_HEADER = re.compile(r"# Qualificazione storica \(\d{4}-\d{2}-\d{2}\): solo manuale, D-055")
# These four jobs receive the preceding job's artifact ID and digest via inputs.
COHORT_LABS = {
    f"storage-452-generation{generation}-runtime-labs.yml" for generation in (29, 31, 32, 33)
}
# Literal GitHub-hosted labels reviewed for this repository. An expression,
# private label or runner group must be treated as potentially self-hosted.
HOSTED_LABELS = {"ubuntu-latest", "ubuntu-24.04", "windows-2022"}
RESTORE_CHECKOUT = "Restore full checkout"
SPARSE_JOBS = {
    "d213-databases": "plan apply bootstrap",
    "gateway-authority-module-release": "plan apply migrate rollback",
    "gateway-analysis-batch-module-release": "plan apply rollback",
    "gateway-iam-adapter-module-release": "plan apply migrate rollback",
    "gateway-source-api-module-release": "plan apply rollback",
    "ingestion-module-release": "plan apply migrate rollback",
    "mcp-module-release": "plan apply migrate mcp-retention-admin-032 analysis-retention-once rollback",
    "module-install": "plan apply rollback",
    "onboarding-module-release": "plan apply migrate rollback",
    "semantic-a2-cutover": "plan apply migrate sign",
    "semantic-database-migration": "plan",
    "source-api-quota": "plan",
    "semantic-module-release": "plan apply migrate rollback",
    "udp-module-release": "plan apply migrate rollback",
    "vertical-mock-admin": "intent",
    "vertical-mock-module-release": "plan apply",
}


def needs_manual_dispatch(job, local_workflows):
    if "runs-on" not in job:
        # Local callees are scanned independently: workflow_call itself is
        # forbidden on a VPS workflow. A remote callee has unknown runners.
        return job.get("uses") not in local_workflows
    selector = job["runs-on"]
    if isinstance(selector, dict) and set(selector) == {"labels"}:
        selector = selector["labels"]
    labels = selector if isinstance(selector, list) else [selector]
    return not labels or any(
        not isinstance(label, str) or label not in HOSTED_LABELS for label in labels
    )


def event_names(workflow):
    # SafeLoader (YAML 1.1) decodes an unquoted 'on' key as True.
    events = workflow.get("on", workflow.get(True))
    if isinstance(events, str):
        return [events]
    if isinstance(events, (dict, list)):
        return list(events)
    return []


def calls_cohort_lab(job):
    target = job.get("uses", "").split("@", 1)[0].lower()
    directory, _, name = target.rpartition("/")
    return directory in {"./.github/workflows", "gionob/ouf-deploy/.github/workflows"} and name in COHORT_LABS


# A mutation that can wait keeps its approval in a separate job, so that a failed-job
# rerun does not ask for it again. The executor counts the same environment approvals.
SEPARATE_REVIEWS = {"d213-databases", "gateway-release", "module-install", "semantic-a2-cutover"}


def needs_of(job):
    value = job.get("needs", [])
    return [value] if isinstance(value, str) else value


class ManualVpsWorkflows(unittest.TestCase):
    def assert_review(self, jobs, phase, workflow):
        job, name = jobs[phase], "review_" + phase
        review = jobs[name]
        self.assertNotIn("environment", job, phase)
        self.assertIn(name, needs_of(job))
        self.assertEqual(review["environment"], "ouf-vps-privileged", name)
        self.assertIn(review["runs-on"], HOSTED_LABELS)
        self.assertEqual(review["name"], "review " + job["name"])
        self.assertEqual(review["steps"], [{"run": 'echo "Review recorded"'}])
        self.assertNotIn("continue-on-error", review)
        condition = str(job.get("if", ""))
        self.assertNotIn("always()", condition)
        self.assertNotIn("failure()", condition)
        if workflow == "gateway-release" and phase == "apply":
            # D213 verifies the parent approval again at apply (test_window_one_review_and_same_run_retry).
            self.assertEqual(review["needs"], "plan")
            self.assertEqual(review["if"], "needs.plan.outputs.phase == 'apply' && inputs.window_run == ''")
            self.assertEqual(condition, (
                "!cancelled() && needs.plan.result == 'success' && needs.plan.outputs.phase == 'apply' && "
                "(needs.review_apply.result == 'success' || (inputs.action == 'release' && "
                "inputs.window_run != '' && needs.review_apply.result == 'skipped'))"
            ))
        elif "cancelled()" in condition:
            # A status function drops the implicit success(): the review must be explicit.
            clause = f"needs.{name}.result == 'success'"
            self.assertRegex(condition, re.escape(clause) + r"(?: &&|\s*(?:\}\})?$)")
            self.assertNotIn("||", condition.split(clause)[0])

    def test_separate_reviews_cannot_be_skipped(self):
        for name in SEPARATE_REVIEWS:
            with self.subTest(workflow=name):
                jobs = yaml.safe_load((WORKFLOWS / (name + ".yml")).read_bytes())["jobs"]
                phases = {key for key in jobs if not key.startswith("review_")} - {"intent", "plan"}
                if name == "d213-databases":
                    self.assertEqual(jobs["bootstrap"]["needs"], "apply")
                    self.assertNotIn("environment", jobs["bootstrap"])
                    phases.remove("bootstrap")
                if name == "module-install":
                    self.assertEqual(jobs["review_apply"]["if"], "inputs.window_run == ''")
                    self.assertIn("inputs.window_run != '' && needs.review_apply.result == 'skipped'", jobs["apply"]["if"])
                self.assertTrue(phases)
                self.assertEqual({key for key in jobs if key.startswith("review_")}, {"review_" + p for p in phases})
                self.assertNotIn("environment", jobs["plan"])
                for phase in phases:
                    self.assert_review(jobs, phase, name)

    def test_release_plan_runs_on_vps_and_only_mutations_use_environment(self):
        for name in ("onboarding-module-release", "mcp-module-release", "udp-module-release",
                     "semantic-module-release", "ingestion-module-release", "vertical-mock-module-release",
                     "gateway-authority-module-release", "gateway-iam-adapter-module-release",
                     "gateway-source-api-module-release", "gateway-analysis-batch-module-release", "gateway-release",
                     "semantic-a2-cutover", "semantic-database-migration", "source-api-quota"):
            with self.subTest(workflow=name):
                jobs = yaml.safe_load((WORKFLOWS / (name + ".yml")).read_bytes())["jobs"]
                self.assertEqual(jobs["plan"]["runs-on"][-1], "ouf-vps-test" if name == "vertical-mock-module-release"
                                 else "${{ vars.OUF_RUNNER_LABEL }}")
                self.assertNotIn("environment", jobs["plan"])
                if name not in SEPARATE_REVIEWS:
                    for phase in jobs.keys() - {"intent", "plan"}:
                        self.assertEqual(jobs[phase]["environment"], "ouf-vps-privileged", phase)
                if name in ("onboarding-module-release", "udp-module-release", "semantic-module-release", "ingestion-module-release"):
                    self.assertEqual(jobs["plan"]["if"], "inputs.return_plan == ''")
                    rollback = jobs["rollback"]
                    self.assertEqual(rollback["needs"], "intent")
                    self.assertEqual(rollback["if"], "inputs.return_plan != ''")
                    self.assertEqual(rollback["env"]["PHASE"], "rollback")
                    self.assertEqual(rollback["runs-on"], jobs["plan"]["runs-on"])
                if name == "gateway-release":
                    self.assertEqual(jobs["return"]["needs"], ["plan", "review_return"])
                    self.assertEqual(jobs["review_return"]["needs"], "plan")
                    self.assertEqual(jobs["review_return"]["if"], "needs.plan.outputs.phase == 'return'")
                    self.assertEqual(jobs["plan"]["needs"], "intent")
                    for phase, parent in (("plan", "intent"), ("return", "plan")):
                        self.assertEqual(jobs[phase]["if"], f"needs.{parent}.outputs.phase == '{phase}'")
                        self.assertEqual(jobs[phase]["env"]["PHASE"], phase)
                    self.assertEqual(jobs["apply"]["needs"], ["plan", "review_apply"])

    def test_gateway_source_api_release_and_transport_require_protected_default_branch(self):
        for name, job in (("gateway-source-api-module-release", "intent"),
                          ("gateway-analysis-batch-module-release", "intent"),
                          ("java-module-artifact-transport", "transport"), ("source-api-quota", "intent")):
            with self.subTest(workflow=name):
                workflow = yaml.safe_load((WORKFLOWS / (name + ".yml")).read_bytes())
                self.assertEqual(workflow["jobs"][job]["if"],
                                 "github.ref_type == 'branch' && github.ref_protected && github.run_attempt == '1'"
                                 " && github.ref_name == github.event.repository.default_branch")

    def test_quota_dispatch_has_no_inputs_and_uses_approved_digest(self):
        workflow = yaml.safe_load((WORKFLOWS / "source-api-quota.yml").read_bytes())
        self.assertEqual(workflow.get("on", workflow.get(True)), "workflow_dispatch")
        self.assertEqual(workflow["permissions"], {})
        self.assertEqual(workflow["concurrency"],
                         {"group": "ouf-vps-privileged-operations", "cancel-in-progress": False})
        plan, apply = (workflow["jobs"][job] for job in ("plan", "apply"))
        self.assertEqual(plan["needs"], "intent")
        self.assertEqual(apply["needs"], "plan")
        self.assertEqual(apply["name"], "apply ${{ needs.plan.outputs.digest }}")
        self.assertEqual(apply["env"]["DIGEST"], "${{ needs.plan.outputs.digest }}")

    def test_apisix_runtime_key_uses_one_review_and_checks_out_each_vps_phase(self):
        workflow = yaml.safe_load((WORKFLOWS / "apisix-runtime-key.yml").read_bytes())
        self.assertEqual(event_names(workflow), ["workflow_dispatch"])
        self.assertEqual(workflow["concurrency"]["group"], "ouf-vps-privileged-operations")
        jobs = workflow["jobs"]
        self.assertEqual(jobs["verify"]["needs"], ["plan", "apply"])
        self.assertEqual({name for name, job in jobs.items() if "environment" in job}, {"apply", "return"})
        for phase in ("plan", "apply", "verify", "return"):
            job = jobs[phase]
            self.assertEqual(job["runs-on"][-1], "${{ vars.OUF_RUNNER_LABEL }}")
            self.assertIn("git sparse-checkout disable", job["steps"][1]["run"])
            self.assertEqual(job["name"], phase + " ${{ needs." + (
                "intent" if phase in ("plan", "return") else "plan") + ".outputs.digest }}")

    def test_gateway_source_api_transport_dispatch(self):
        workflow = yaml.safe_load((WORKFLOWS / "java-module-artifact-transport.yml").read_bytes())
        self.assertEqual(event_names(workflow), ["workflow_dispatch"])
        events = workflow.get("on", workflow.get(True))
        module = events["workflow_dispatch"]["inputs"]["module"]
        self.assertIn("gateway-source-api", module["options"])
        job = workflow["jobs"]["transport"]
        self.assertEqual(job["environment"], "ouf-vps-privileged")
        step = next(s for s in job["steps"] if s.get("name") ==
                    "Verify publisher, original ZIP and image archive in the installation inbox")
        self.assertEqual(step["env"]["GATEWAY_SOURCE_API_PROFILE"],
                         "${{ vars.GATEWAY_SOURCE_API_RELEASE_TRANSPORT_PROFILE }}")
        self.assertEqual(step["env"]["INBOX"], "${{ vars.MODULE_RELEASE_INBOX }}")
        self.assertIn('gateway-source-api) PROFILE="$GATEWAY_SOURCE_API_PROFILE" ;;', step["run"])
        self.assertIn("gateway-analysis-batch", module["options"])
        self.assertEqual(step["env"]["GATEWAY_ANALYSIS_BATCH_PROFILE"],
                         "${{ vars.GATEWAY_ANALYSIS_BATCH_RELEASE_TRANSPORT_PROFILE }}")
        self.assertIn('gateway-analysis-batch) PROFILE="$GATEWAY_ANALYSIS_BATCH_PROFILE" ;;', step["run"])

    def test_gateway_analysis_batch_release_uses_original_digest_for_rollback(self):
        workflow = yaml.safe_load((WORKFLOWS / "gateway-analysis-batch-module-release.yml").read_bytes())
        self.assertEqual(event_names(workflow), ["workflow_dispatch"])
        inputs = workflow.get("on", workflow.get(True))["workflow_dispatch"]["inputs"]
        self.assertEqual(set(inputs), {"return_plan"})
        self.assertEqual(workflow["env"]["MODULE"], "gateway-analysis-batch")
        intent, plan, apply, rollback = (workflow["jobs"][phase] for phase in ("intent", "plan", "apply", "rollback"))
        self.assertEqual(intent["steps"][0]["env"]["RETURN_PLAN"], "${{ inputs.return_plan }}")
        self.assertEqual(plan["needs"], "intent")
        self.assertEqual(plan["if"], "inputs.return_plan == ''")
        self.assertEqual(apply["needs"], "plan")
        self.assertEqual(apply["env"]["DIGEST"], "${{ needs.plan.outputs.digest }}")
        self.assertEqual(rollback["needs"], "intent")
        self.assertEqual(rollback["if"], "inputs.return_plan != ''")
        self.assertEqual(rollback["env"], {"PHASE": "rollback", "DIGEST": "${{ needs.intent.outputs.digest }}"})

    def test_repository_workflows(self):
        files = sorted([*WORKFLOWS.glob("*.yml"), *WORKFLOWS.glob("*.yaml")])
        self.assertTrue(files, f"No workflows under {WORKFLOWS}")
        local_workflows = {f"./.github/workflows/{path.name}" for path in files}
        # Cross-check the inventory so deleting only a header cannot unprotect a workflow.
        historical = set(re.findall(r"^\| \[([^\]]+)\]\([^)]+\) \| QUALIFICAZIONE STORICA \|",
                                    INVENTORY.read_text(encoding="utf-8"), re.MULTILINE))
        self.assertTrue(historical, "Missing historical workflow inventory")
        self.assertFalse(historical.difference(path.name for path in files), "Obsolete historical inventory entry")
        for path in files:
            with self.subTest(workflow=path.name):
                source = path.read_text(encoding="utf-8-sig")
                workflow = yaml.safe_load(source)
                marked = HISTORICAL_HEADER.fullmatch(source.splitlines()[0]) is not None
                self.assertEqual(marked, path.name in historical, f"{path.name}: check historical header and inventory")
                events = event_names(workflow)
                if marked:
                    expected = "workflow_call" if path.name in COHORT_LABS else "workflow_dispatch"
                    self.assertEqual(events, [expected], f"{path.name}: expected only {expected}")
                guarded = [
                    name for name, job in workflow["jobs"].items()
                    if needs_manual_dispatch(job, local_workflows) or calls_cohort_lab(job)
                ]
                if guarded:
                    self.assertEqual(events, ["workflow_dispatch"],
                                     f"{path.name}: jobs {guarded} require workflow_dispatch only")

    def test_self_hosted_checkout_modes(self):
        sparse_jobs = set()
        for path in sorted([*WORKFLOWS.glob("*.yml"), *WORKFLOWS.glob("*.yaml")]):
            workflow = yaml.safe_load(path.read_bytes())
            for name, job in workflow["jobs"].items():
                if "runs-on" not in job:
                    continue
                self_hosted = needs_manual_dispatch(job, set())
                with self.subTest(workflow=path.name, job=name):
                    steps = job.get("steps", [])
                    expected_restores = []
                    for index, step in enumerate(steps):
                        if not step.get("uses", "").lower().startswith("actions/checkout@"):
                            continue
                        options = step.get("with", {})
                        if "sparse-checkout" in options:
                            sparse_jobs.add((path.stem, name))
                            expected = {"persist-credentials": False, "sparse-checkout": ".github/scripts"}
                            if path.stem == "mcp-module-release":
                                expected.update({
                                    "sparse-checkout": "/.github/scripts/\n/scripts/mcp-retention-release.py\n",
                                    "sparse-checkout-cone-mode": False,
                                })
                            elif path.stem == "vertical-mock-admin":
                                expected["sparse-checkout"] = "tools/module_release\ntools/privileged_executor\n"
                            self.assertEqual(options, expected)
                        elif self_hosted:
                            expected_restores.append(index + 1)

                    restores = [index for index, step in enumerate(steps) if step.get("name") == RESTORE_CHECKOUT]
                    self.assertEqual(restores, expected_restores)
                    for index in restores:
                        step = steps[index]
                        self.assertEqual(set(step), {"name", "shell", "run"})
                        self.assertEqual(step["shell"], "bash")
                        checkout_path = steps[index - 1].get("with", {}).get("path")
                        git = f"git -C {checkout_path}" if checkout_path else "git"
                        self.assertIn(f"! {git} sparse-checkout disable ||", step["run"])
                        paths = re.findall(r"! -[fd] ([^\s]+)", step["run"])
                        self.assertTrue(paths, "Check required paths after restoring the full checkout")
                        for required in paths:
                            if checkout_path:
                                self.assertTrue(required.startswith(f"{checkout_path}/"), required)
                            else:
                                self.assertTrue((WORKFLOWS.parents[1] / required).exists(), required)
                        self.assertIn("echo 'HELD RUNNER_SPARSE_CHECKOUT' >&2\n  exit 2", step["run"])

        self.assertEqual(sparse_jobs, {
            (workflow, job) for workflow, jobs in SPARSE_JOBS.items() for job in jobs.split()
        })

    def test_cohort_lab_callers(self):
        lab = "storage-452-generation33-runtime-labs.yml"
        self.assertTrue(calls_cohort_lab({"uses": f"./.github/workflows/{lab}"}))
        self.assertTrue(calls_cohort_lab({"uses": f"GioNob/ouf-deploy/.github/workflows/{lab}@main"}))
        self.assertFalse(calls_cohort_lab({"uses": "./.github/workflows/other.yml"}))
        self.assertFalse(calls_cohort_lab({"runs-on": "ubuntu-latest"}))

    def test_event_syntax(self):
        for key in ["on", '"on"']:
            for value, expected in [
                ("workflow_dispatch", ["workflow_dispatch"]),
                ("[workflow_dispatch]", ["workflow_dispatch"]),
                ("{workflow_dispatch: {inputs: {ticket: {type: string}}}}", ["workflow_dispatch"]),
                ("push", ["push"]),
                ("[workflow_dispatch, pull_request]", ["workflow_dispatch", "pull_request"]),
                ("{workflow_dispatch: {}, schedule: []}", ["workflow_dispatch", "schedule"]),
            ]:
                with self.subTest(key=key, value=value):
                    self.assertEqual(event_names(yaml.safe_load(f"{key}: {value}")), expected)

    def test_runner_selectors(self):
        for selector in [
            "self-hosted", "ouf-vps-test", ["linux", "SELF-HOSTED"],
            "${{ matrix.runner }}", {"group": "private"}, {"labels": ["ouf-vps-test"]},
            ["ubuntu-24.04", "self-hosted"],
        ]:
            with self.subTest(selector=selector):
                self.assertTrue(needs_manual_dispatch({"runs-on": selector}, set()))
        for selector in ["ubuntu-24.04", ["ubuntu-latest"], {"labels": "windows-2022"}]:
            self.assertFalse(needs_manual_dispatch({"runs-on": selector}, set()))


if __name__ == "__main__":
    unittest.main()
