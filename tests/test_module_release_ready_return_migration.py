"""Independent return cases: migration."""
from contextlib import ExitStack
from pathlib import Path
import unittest
from unittest.mock import patch
from tools.module_release import operation as op
from module_release_return_cases import Crash, ReturnCases


class ReadyReturn(ReturnCases, unittest.TestCase):
    def test_DEP_58QG_02_migration_single_loss_matrix(self):
        self.bound_migration_cuts = set()
        cells = rows = 0
        for scenario in ("dedicated", "spring-flyway", "spring-proof", "spring-reader"):
            mode = "dedicated" if scenario == "dedicated" else "spring-flyway"
            points = ["migration-review-consumed.json", "release-signal.json", "signal", "receipt.json"]
            if mode == "dedicated":
                points += ["migration-intent.json", "migrate", "migration-complete.json"]
            if scenario == "spring-proof":
                points += ["flyway-plan.json", "release-signal.json.failure"]
            if scenario == "spring-reader":
                points += ["flyway-reader.json"]
            for point in points:
                for after in (False, True):
                    rt, _ = self.case(database=mode == "dedicated")
                    rt.p["migration"]["mode"] = mode
                    if mode == "dedicated":
                        self.dedicated_database(rt)
                    plan = op.plan(rt.p, rt)["plan"]
                    stamp = op.digest(plan)
                    stage = op.apply(rt.p, stamp, rt, defer_migration=True)
                    def cut(name, fn, *args, **kwargs):
                        if name == point and not after:
                            raise Crash()
                        result = fn(*args, **kwargs)
                        if name == point and after:
                            raise Crash()
                        if name == "signal" and scenario == "spring-proof":
                            raise OSError("lost response after delivery")
                        return result
                    record = op.record
                    with ExitStack() as stack:
                        stack.enter_context(patch.object(op, "record", lambda d, n, v: cut(n, record, d, n, v)))
                        if scenario in ("spring-proof", "spring-reader"):
                            rt.flyway_peer = {"database": "fixture"}
                            proof = {"review": "fixture"}
                            error = op.Held("FLYWAY_READ_FAILED") if scenario == "spring-reader" else None
                            stack.enter_context(patch.object(op.flyway, "checkpoint", return_value=proof, side_effect=error))
                            stack.enter_context(patch.object(op.flyway, "verify", return_value=None))
                        for name in ("signal", "migrate"):
                            original = getattr(rt, name)
                            stack.enter_context(patch.object(rt, name,
                                lambda *a, n=name, fn=original: cut(n, fn, *a)))
                        with self.assertRaises(Crash, msg=(scenario, point, after)):
                            op.migrate(rt.p, stamp, stage["migrationSha256"], rt)
                    if point in self.SPRING_FILES:
                        self.assertEqual((Path(rt.p["journal"]) / stamp / point).exists(), after)
                    cells += self.loss_row(rt, plan, (scenario, point, after))
                    rows += 1
        print(f"D-080 migration: {rows} interruption boundaries, {cells} cases", flush=True)
