"""CSV v2 row identity and column access, using the existing offline exports."""
from copy import deepcopy
import json
import re
import unittest

from tests.test_csv_v2_options import LIVE, TERMS, export, local_export, proposed
from tools.module_release import contract, reviewed
from tools.row_model_profiles import csv_v2 as csv, profile


KEY = {
    "gateway": "--csv-local-key",
    "udp": "ouf.udp.deferred-visibility.csv-local-key-enabled",
    "ingestion": "ouf.ingestion.mapping-bundle.csv-local-key-enabled",
    "semantic": "ouf.semantic.row-model.csv-local-key-enabled",
    "onboarding": "ouf.onboarding.row-model.csv-local-key-enabled",
    "mcp": "OUF_ANALYSIS_CSV_LOCAL_KEY_ENABLED",
}
ACCESS = {"onboarding": "ouf.onboarding.row-model.csv-column-access-v1"}
GROUPS = {"localKey": KEY, "columnAccess": ACCESS}
ACCESS_ENV = "OUF_ONB_ROW_MODEL_CSV_COLUMN_ACCESS_V1"


def select(data, groups):
    for selector, switches in groups.items():
        data[selector] = True
        for module, key in switches.items():
            data["properties"][module][key] = "true"
    return data


class CsvSwitches(unittest.TestCase):
    def test_selectors(self):
        baseline = csv.prepare(export())
        self.assertEqual(csv.prepare(dict(export(), localKey=False, columnAccess=False)), baseline)
        for name, group in GROUPS.items():
            for value in ("true", 1, 0, None):
                with self.subTest(name=name, value=value), self.assertRaisesRegex(csv.Mismatch, name):
                    csv.prepare({**export(), name: value})
            data = select(export(), {name: group})
            plan = csv.prepare(data)
            for module, key in group.items():
                for phase, before, after in (("install", None, "false"), ("activate", "false", "true"),
                                             ("rollback", "true", "false")):
                    rows = proposed(plan, phase)
                    delta = dict(name=key, before=before, after=after)
                    self.assertIn(delta, rows[module])
                    partial = deepcopy(rows)
                    partial[module].remove(delta)
                    with self.subTest(module=module, phase=phase), self.assertRaisesRegex(csv.Mismatch, re.escape(key)):
                        csv.pre_apply(data, phase, partial)
                for value in (None, "false", True):
                    bad = deepcopy(data)
                    if value is None:
                        del bad["properties"][module][key]
                    else:
                        bad["properties"][module][key] = value
                    with self.subTest(module=module, value=value), self.assertRaises(csv.Mismatch):
                        csv.prepare(bad)
            with self.assertRaisesRegex(csv.Mismatch, "csv-execution-v2"):
                profile.csv_delivery(data, "activate", proposed(plan, "activate"))
            del data[name]
            with self.assertRaises(csv.Mismatch):
                csv.prepare(data)

    def test_gateway_requires_v2(self):
        data = select(export(), GROUPS)
        flag = "OUF_GATEWAY_INCLUDE_ROW_MODEL_V2"
        data["properties"]["gateway"][flag] = "false"
        with self.assertRaisesRegex(csv.Mismatch, flag):
            csv.prepare(data)

    def test_combined_delivery_and_return(self):
        groups = dict(GROUPS, liveCatalog={"semantic": LIVE, "mcp": TERMS})
        data = select(local_export(), groups)
        plan = csv.prepare(data)
        for phase in ("install", "rollback"):
            delivery = profile.csv_delivery(data, phase, proposed(plan, phase))
            for group in groups.values():
                for module, key in group.items():
                    if module in ("gateway", "semantic"):
                        rows = delivery[module]
                    else:
                        key = ACCESS_ENV if key == ACCESS["onboarding"] else csv.environment(key)
                        rows = delivery[module]["configDelta"]["env"]
                        self.assertEqual(delivery[module]["csvV2"]["expected"][key], "false")
                    self.assertIn(dict(name=key, before=None if phase == "install" else "true", after="false"), rows)
        for name, group in groups.items():
            del data[name]
            for module, key in group.items():
                del data["properties"][module][key]
                data["before"][module][key] = "false"
        self.assertEqual(csv.prepare(data), csv.prepare(local_export()))
        for group in GROUPS.values():
            for module, key in group.items():
                bad = deepcopy(data)
                bad["before"][module][key] = "true"
                with self.subTest(module=module), self.assertRaisesRegex(csv.Mismatch, re.escape(key)):
                    csv.prepare(bad)

    def test_effective_off_and_activation_gate(self):
        # Semantic is delivered as owner rows. Exercise the shared guard directly
        # without turning those rows into a new type of release.
        for module, key in [*KEY.items(), *ACCESS.items()]:
            if module == "gateway":
                continue
            name = ACCESS_ENV if key == ACCESS["onboarding"] else csv.environment(key)
            expected = {"BASELINE": "false"}
            proof = dict(module=module, phase="install", export="sha256:" + "a" * 64, retained=[],
                         delta=contract.digest(dict(env=[], directories=[])), expected=expected)
            entry = dict(module=module, csvV2=proof)
            off, on = name + "=false", name + "=true"
            base = ["BASELINE=false"]
            previous = {"Env": base + [off]}
            with self.subTest(module=module, name=name):
                reviewed.check_csv_projection(entry, {"Env": base}, {})
                reviewed.check_csv_projection(entry, previous, {"Env": [on]})
                for request, image in (({"Env": base + [on]}, {}), ({"Env": base}, {"Env": [on]}),
                                       ({"Env": base + ["SPRING_APPLICATION_JSON=" + json.dumps({key: True})]}, {})):
                    with self.assertRaisesRegex(contract.Held, "CSV_PROPERTY/" + name):
                        reviewed.check_csv_projection(entry, request, image)
                expected[name] = "false"
                if module == "mcp":
                    override = {"Env": base + [on, "SPRING_APPLICATION_JSON=" + json.dumps({key: False})]}
                else:
                    override = dict(previous, Cmd=["java", "-jar", "app.jar", "--" + key + "=true"])
                with self.assertRaisesRegex(contract.Held, "CSV_PROPERTY/" + name):
                    reviewed.check_csv_projection(entry, override, {})
                proof["phase"] = "rollback"
                expected[name] = "true"
                with self.assertRaisesRegex(contract.Held, "CSV_PROPERTY/" + name):
                    reviewed.check_csv_projection(entry, {"Env": base + [on]}, {})
                proof["phase"] = "activate"
                with self.assertRaisesRegex(contract.Held, "CSV_EXECUTION_APPROVAL_REQUIRED"):
                    reviewed.check_csv_projection(entry, previous, {})
