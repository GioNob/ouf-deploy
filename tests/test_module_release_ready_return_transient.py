"""Independent return cases for transient errors and immediate exits."""
from contextlib import ExitStack
import unittest
from unittest.mock import patch
import test_module_release as fixture
from tools.module_release import operation as op
from module_release_return_cases import ReturnCases, interrupted


class ReadyReturn(ReturnCases, unittest.TestCase):
    def test_DEP_58QG_02_publication_and_transient_return_cuts(self):
        self.bound_migration_cuts = set()
        points = {"apply": ["cleanup-plan.json", "cleanup-owner.json"],
                  "return": ["private-plan.json", "private-owner.json", "rename-lock"],
                  "late-signal": ["recycle-ready.json"], "failed-restore": ["receipt.json"],
                  "dedicated": ["migration-plan.json", "stage.json"],
                  "spring-flyway": ["migration-plan.json", "stage.json"]}
        rows = cells = 0
        for scenario, cuts in points.items():
            for point in cuts:
                for after in (False, True):
                    rt, plan = self.case(database=scenario != "spring-flyway")
                    phase = "apply"
                    with ExitStack() as stack:
                        if scenario in ("dedicated", "spring-flyway"):
                            phase = "stage"
                            rt.p["migration"]["mode"] = scenario
                            if scenario == "dedicated":
                                self.dedicated_database(rt)
                            plan = op.plan(rt.p, rt)["plan"]
                        elif scenario == "failed-restore":
                            rt.fault = "readiness"
                            start = rt.start
                            def transient(cid):
                                if cid == fixture.OLD:
                                    raise OSError("fixture")
                                start(cid)
                            stack.enter_context(patch.object(rt, "start", transient))
                        elif scenario in ("return", "late-signal"):
                            phase = "return"
                            self.assertEqual(op.apply(rt.p, op.digest(plan), rt)["status"], "READY")
                            if scenario == "late-signal":
                                for claim in ("restore-signal.json", "restore-recycle.json"):
                                    self.assertEqual(interrupted(rt, plan, phase, claim, True)[0], "crash")
                                rt.signal(fixture.OLD)
                        self.assertEqual(interrupted(rt, plan, phase, point, after)[0], "crash")
                    cells += self.loss_row(rt, plan, (scenario, point, after))
                    rows += 1
        print(f"D-080 publication and recovery: {rows} interruption boundaries, {cells} cases", flush=True)

    def test_DEP_58QG_02_immediate_exit_single_loss_matrix(self):
        cells = 0
        for cut, after in (("new-start", True), ("candidate-epoch.json", False), ("candidate-epoch.json", True),
                           ("start-generation.json", False), ("start-generation.json", True)):
            rt, plan = self.case(database=True)
            self.assertEqual(interrupted(rt, plan, "apply", cut, after)[0], "crash")
            rt.stop(fixture.NEW)
            cells += self.loss_row(rt, plan, ("exited", cut, after), ambiguous_exit=True)
        print(f"D-080 exited: 5 interruption boundaries, {cells} cases", flush=True)
