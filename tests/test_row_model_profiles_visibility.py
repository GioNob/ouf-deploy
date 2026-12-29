"""Settings of the visibility after publication. Synthetic values only."""

import contextlib
import io
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from tools.row_model_profiles import load
from tools.row_model_profiles import __main__ as command, profile, vectors, visibility
from test_row_model_profiles import bundle, save

GATEWAY = "OUF_GATEWAY_INCLUDE_"
UDP, ONB = "OUF_UDP_", "OUF_ONB_ROW_MODEL_"
UDP_DATE, ONB_DATE = UDP + "PERMITS_NOT_BEFORE", ONB + "PERMITS_NOT_BEFORE"
UDP_ON, ONB_ON = UDP + "VISIBILITY_ENABLED", ONB + "VISIBILITY_ENABLED"
RESTORED = "2026-01-02T00:00:00Z"
# The order written by the modules: UDP reading, Gateway routes, UDP decisions, Onboarding last.
ACTIVATION = [
    ONB + "ENABLED", ONB + "V2_ENABLED", ONB + "CSV_COLUMN_ACCESS_V1", "OUF_ONB_ROW_CONTROL_ENABLED",
    "ouf.authorization.ths.enabled", UDP + "DEFERRED_VISIBILITY_ENABLED", "ouf.udp.published-data.enabled",
    GATEWAY + "ROW_MODEL_V2", GATEWAY + "ROW_MODEL_EXCHANGE", GATEWAY + "PUBLISHED_DATA",
    UDP_ON, "ouf.onboarding.published-data.enabled", ONB_ON]


class Visibility(unittest.TestCase):
    def setUp(self):
        self.off = load(visibility.SETTINGS)
        self.on = self.off | {name: "true" for name in ACTIVATION}
        self.channels = load(vectors.DIRECTORY / "row-model-exchange.json")["channels"]
        self.bundle = bundle(self.channels)

    def codes(self, values, routes=None):
        return {code for code, _ in visibility.problems(values, routes or self.bundle)}

    def test_everything_is_off_by_default(self):
        self.assertEqual({v for k, v in self.off.items() if k.lower().endswith("enabled")}, {"false"})
        self.assertEqual(self.off[GATEWAY + "PUBLISHED_DATA"], "false")
        self.assertEqual((self.off[UDP_DATE], self.off[ONB_DATE], self.off["OUF_DISPLAY_TIME_ZONE"]),
                         ("", "1970-01-01T00:00:00Z", ""))
        self.assertEqual(visibility.problems(self.off), [])

    def test_every_step_of_the_documented_order_is_accepted_and_can_be_undone(self):
        values = dict(self.off)
        for name in ACTIVATION:
            values[name] = "true"
            self.assertEqual(self.codes(values), set(), name)
        self.assertEqual(values, self.on)

    def test_each_missing_prerequisite_is_refused(self):
        for name in ACTIVATION[:-1]:
            found = visibility.problems(self.on | {name: "false"}, self.bundle)
            self.assertTrue(any(name in missing for _, missing in found), name)

    def test_udp_accepts_decisions_only_with_the_gateway_routes(self):
        for name in ("PUBLISHED_DATA", "ROW_MODEL_EXCHANGE"):
            values = self.on | {GATEWAY + name: "false", ONB_ON: "false",
                                "ouf.onboarding.published-data.enabled": "false"}
            self.assertIn("GATEWAY_VISIBILITY_ROUTES_OFF", self.codes(values))
        # The switches say what was asked, the bundle says what the Gateway serves.
        self.assertEqual({c for c, _ in visibility.problems(self.on)}, {"GATEWAY_BUNDLE_REQUIRED"})
        for rows in (self.channels[:43], self.channels[:44]):
            self.assertEqual(self.codes(self.on, bundle(rows)), {"GATEWAY_BUNDLE_WITHOUT_VISIBILITY"})
        exposed = bundle(self.channels)
        exposed["resources"][43]["body"]["labels"]["ouf-exposure"] = "public"
        self.assertEqual(self.codes(self.on, exposed), {"GATEWAY_BUNDLE_WITHOUT_VISIBILITY"})

    def test_restore_date_is_the_same_in_the_two_modules(self):
        both = {UDP_DATE: "2026-01-02T01:00:00+01:00", ONB_DATE: RESTORED}
        self.assertEqual(self.codes(self.on | both), set())
        self.assertEqual(self.codes(self.on | both | {ONB_ON: "false"}), set())
        for change in ({UDP_DATE: RESTORED}, {ONB_DATE: RESTORED}, both | {UDP_DATE: "2026-01-02T00:00:01Z"}):
            self.assertEqual(self.codes(self.on | change), {"PERMITS_NOT_BEFORE_DIFFERENT"})
        # With a date Onboarding compares the state with UDP even when its own switch is off.
        self.assertIn("UDP_VISIBILITY_OFF", self.codes(self.off | both))

    def test_formats(self):
        for bad in ("2026-01-02", "2026-01-02T00:00:00", "2026-13-02T00:00:00Z", " " + RESTORED, "yesterday",
                    RESTORED + "'; select 1", "2026-01-02T00:00:00+16:00", "2026-01-02T00:00:00+99:00"):
            for name in (UDP_DATE, ONB_DATE):
                self.assertIn(("PERMITS_NOT_BEFORE_FORMAT", [name]), visibility.problems(self.off | {name: bad}))
        self.assertIn(("PERMITS_NOT_BEFORE_FORMAT", [ONB_DATE]), visibility.problems(self.off | {ONB_DATE: ""}))
        for bad in ("TRUE", "", " true", None, True):
            self.assertEqual(visibility.problems(self.off | {UDP_ON: bad}), [("SETTINGS_LITERAL", [UDP_ON])])
        missing = dict(self.off)
        missing.pop(UDP_ON)
        self.assertEqual(visibility.problems(missing), [("SETTINGS_NAMES", [UDP_ON])])
        self.assertEqual(visibility.problems(self.off | {"typo": "true"}), [("SETTINGS_NAMES", ["typo"])])

    def test_time_zone(self):
        name = "OUF_DISPLAY_TIME_ZONE"
        with patch.object(visibility, "available_timezones", return_value={"Europe/Rome", "localtime"}):
            self.assertEqual(visibility.problems(self.off | {name: "Europe/Rome"}), [])
            for bad in ("Local", "localtime", "Europe/Nowhere", "../Rome", " Europe/Rome", None):
                self.assertEqual(visibility.problems(self.off | {name: bad}), [("TIME_ZONE_UNKNOWN", [name])])
        with patch.object(visibility, "available_timezones", return_value=set()):
            self.assertEqual(visibility.problems(self.off | {name: "Europe/Rome"}),
                             [("TIME_ZONE_DATABASE_REQUIRED", [name])])
            self.assertEqual(visibility.problems(self.off), [])

    def test_command(self):
        with tempfile.TemporaryDirectory() as tmp:
            settings, routes = Path(tmp, "settings.json"), Path(tmp, "bundle.json")

            def run(values, *more):
                save(settings, values)
                out = io.StringIO()
                with patch("sys.argv", ["x", "visibility", str(settings), *more]), contextlib.redirect_stdout(out):
                    command.main()
                return out.getvalue().strip()

            save(routes, self.bundle)
            self.assertEqual(run(self.off), "SETTINGS OK / NO APPLY")
            self.assertEqual(run(self.on, "--bundle", str(routes)), "SETTINGS OK / NO APPLY")
            with self.assertRaises(SystemExit) as held:
                run(self.on | {UDP_DATE: "private-value"}, "--bundle", str(routes))
            self.assertEqual(str(held.exception), "HELD / PERMITS_NOT_BEFORE_FORMAT: " + UDP_DATE)

    def test_who_sends_decisions(self):
        self.assertFalse(visibility.sends(self.off))
        self.assertFalse(visibility.sends(self.on | {ONB_ON: "false"}))
        self.assertTrue(visibility.sends(self.on))
        self.assertTrue(visibility.sends(self.off | {ONB_DATE: RESTORED}))

    def test_matrix_carries_the_settings(self):
        matrix = load(profile.PROFILE)["bindings"]
        self.assertEqual(matrix["gateway"]["--publishedData"], GATEWAY + "PUBLISHED_DATA")
        self.assertEqual(matrix["mcp"]["OUF_DISPLAY_TIME_ZONE"], "OUF_DISPLAY_TIME_ZONE")
        self.assertEqual((matrix["udp"]["ouf.udp.visibility.enabled"], matrix["udp"]["ouf.udp.permits-not-before"]),
                         (UDP_ON, UDP_DATE))
        self.assertEqual((matrix["onboarding"]["ouf.onboarding.row-model.visibility-enabled"],
                          matrix["onboarding"]["ouf.onboarding.row-model.permits-not-before"]), (ONB_ON, ONB_DATE))
        delta = profile.off(matrix, {}, {})
        self.assertEqual({delta[k] for k in (UDP_ON, ONB_ON, GATEWAY + "PUBLISHED_DATA")}, {"false"})
        profile.visibility(delta, {})
        with self.assertRaisesRegex(ValueError, "VISIBILITY_SETTINGS"):
            profile.visibility(delta, {UDP_DATE: RESTORED})


if __name__ == "__main__":
    unittest.main()
