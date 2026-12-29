"""Synthetic installation profiles and public contract."""
import unittest
from test_row_model_profiles import bundle
from tools.row_model_profiles import H, load, profile, vectors, visibility


class Installation(unittest.TestCase):
    def test_pins(self):
        self.assertEqual(vectors.PINS["row-model-exchange"],
                         "sha256:48460bbf05efaa2f89b14a0f5e748b798601f51b0a5288d2c09c9e5dc99ffc65")
        self.assertEqual(vectors.PINS["open-data"],
                         "sha256:45869aeb15c8f0a10316111693a0c29bc137b66d836653664f00ef9f2c9ecde3")
        vectors.verify()

    def example(self):
        return load(vectors.DIRECTORY / "open-data-settings.example.json")["openData"]

    def test_two_sites_and_defaults(self):
        self.assertEqual(profile.open_data({}), {})
        a = self.example()
        self.assertFalse(any(a["switches"].values()))
        b = dict(a, publisher="Editore B", ipaCode="test_b", publicOrigin="https://b.invalid",
                 roots={"person": ["https://b.invalid/Person"]})
        first, second = [profile.open_data(dict(openData=x))["openData"] for x in (a, b)]
        self.assertEqual(first["roots"]["person"], ["https://w3id.org/italia/onto/CPV/Person",
                                                   "http://xmlns.com/foaf/0.1/Person"])
        self.assertEqual(second["roots"]["person"], b["roots"]["person"])
        self.assertEqual(first["roots"]["organization"], ["https://w3id.org/italia/onto/COV/Organization",
                                                         "http://xmlns.com/foaf/0.1/Organization"])
        self.assertEqual(first["roots"]["address"], ["https://w3id.org/italia/onto/CLV/Address",
                                                    "https://w3id.org/italia/onto/CLV/Geometry"])
        for name in ("organization", "address"):
            self.assertEqual(second["roots"][name], first["roots"][name])
            self.assertEqual(len(first["roots"][name]), 2)
        self.assertEqual(H(load(profile.PROFILE)),
                         "sha256:7d0d6ab537adea72f5b70dd4af41127a38c090e49ae18f8fa05c2a2d5fed34c8")

    def test_diagnostics(self):
        a = self.example()
        for key in a.keys() - {"roots"}:
            with self.subTest(key=key), self.assertRaisesRegex(visibility.Refused, key):
                profile.open_data(dict(openData={k: v for k, v in a.items() if k != key}))
        for key, value, reason in [
                ("publicOrigin", "http://a.invalid", "publicOrigin"),
                ("path", "/../x", "path"), ("path", "/Dati", "path"), ("path", "/dati_aperti", "path"),
                ("path", "/api/dati", "path"), ("path", "/mcp", "path"), ("offices", {"unit": {"name": "Unit"}}, "email"),
                ("offices", {"unit": {"name": "Unit", "email": "wrong"}}, "email"),
                ("roots", {"address": []}, "address"), ("limits", {}, "limits"),
                ("roots", {"person": [f"https://a.invalid/{i}" for i in range(32)]}, "roots"),
                ("includeTerritorial", "false", "includeTerritorial")]:
            with self.subTest(key=key), self.assertRaisesRegex(visibility.Refused, reason):
                profile.open_data(dict(openData=a | {key: value}))

    def test_path_as_the_gateway_accepts_it(self):
        for path in ("/opendata", "/dati-aperti/v1", "/apis", "/dati/api"):
            profile.open_data(dict(openData=dict(self.example(), path=path)))

    def test_private_routes_when_gateway_is_planned(self):
        rows = load(vectors.DIRECTORY / "row-model-exchange.json")["channels"]
        profile.packaged(bundle(rows[:16]), rows)
        data = profile.open_data({"openData": dict(self.example(), stableRowIds=True,
                                 switches=dict.fromkeys(self.example()["switches"], True))})["openData"]
        package = bundle(rows)
        route = {"name": "public-open-data", "uri": "/opendata/*",
                 "labels": {"ouf-file-stem": "dati"}, "vars": [["uri", "~~", "^/opendata/(?:x)"]]}
        with self.assertRaisesRegex(ValueError, "openData.path"):
            profile.packaged(package, rows, open_data=data)
        package["resources"].append({"kind": "routes", "body": route})
        profile.packaged(package, rows, open_data=data)
        for key, bad in (("uri", "/other/*"), ("vars", [["uri", "~~", "^/other/"]])):
            original, route[key] = route[key], bad
            with self.assertRaisesRegex(ValueError, "openData.path"):
                profile.packaged(package, rows, open_data=data)
            route[key] = original
        for missing in rows[-3:]:
            incomplete = bundle([r for r in rows if r != missing])
            with self.assertRaisesRegex(ValueError, "MISSING_EXCHANGE_ROUTE"):
                profile.packaged(incomplete, rows, open_data=data)

    def test_order_and_stable_rows(self):
        a = dict(self.example(), stableRowIds=True)
        for key in ("semantic", "udp", "gateway", "mcp", "onboarding"):
            a["switches"][key] = True
            profile.open_data(dict(openData=a))
            with self.assertRaisesRegex(visibility.Refused, "stableRowIds"):
                profile.open_data(dict(openData=dict(a, stableRowIds=False)))
        for key in ("semantic", "udp", "gateway", "mcp"):
            with self.assertRaisesRegex(visibility.Refused, key):
                profile.open_data(dict(openData=dict(a, switches=a["switches"] | {key: False})))
