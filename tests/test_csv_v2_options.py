"""Installation choices, using only the two existing offline fixtures."""
from copy import deepcopy
from hashlib import sha256
import json
import re
import unittest

from tests.test_analysis_mandate_deploy import fixture
from tools.analysis_mandate_deploy import profile as m8
from tools.module_release import config_delta, contract, reviewed
from tools.row_model_profiles import csv_v2 as csv, profile


AUTH = m8.AUTH_PREFIX
LIVE = "ouf.semantic.row-model.live-catalog"
TERMS = "OUF_ANALYSIS_CSV_MISSING_TERMS_ENABLED"
V3 = "ouf.analysis.batch.installation.v3"
ISSUER = "https://issuer.invalid/realms/example"
LOCAL = {
    "local.plan-client": "fixture-plan", "local.audience": "fixture-revocation",
    "local.operator-role": "fixture-role", "local.revoke-scope": "fixture.revoke",
    "local.freshness-ms": "10000", "local.tenant": "fixture-tenant",
    "local.keycloak.realm": "example", "local.keycloak.token-uri": ISSUER + "/token",
    "local.keycloak.introspection-uri": ISSUER + "/introspect",
    "local.keycloak.users-uri": "https://issuer.invalid/admin/realms/example/users",
    "local.keycloak.client-id": "fixture-lookup", "local.keycloak.secret-file": "/run/fixture/lookup",
    "local.keycloak.ssl-bundle": "fixture-trust", "local.keycloak.tenant-attribute": "tenant",
    "local.keycloak.actor-attribute": "actor", "local.keycloak.tenant-claim": "tenant",
    "local.keycloak.timeout-ms": "2000", "local.keycloak.max-bytes": "65536",
}


def export():
    example = csv.load(csv.PROFILE.with_name("csv-v2.example.json"))
    return json.loads(re.sub(r"<([a-z0-9-]+)>", r"\1", json.dumps(example)))


def local_export():
    data = export()
    data = json.loads(json.dumps(data).replace(data["owners"]["issuer"], ISSUER))
    data["mandateMode"] = "LOCAL"
    del data["owners"]["rights"]
    auth = data["properties"]["onboarding"]
    del auth[AUTH + "rights-uri"], auth[AUTH + "rights-ssl-bundle"]
    auth.update({AUTH + key: value for key, value in LOCAL.items()})
    auth[AUTH + "local.tenant"] = data["owners"]["tenant"]
    auth[AUTH + "mode"] = "LOCAL"
    data["properties"]["gateway"].update({
        "--analysis-batch-contract": V3, "contract": V3,
        "localClock.mode": "linux-adjtimex", "localClock.maxErrorMs": "1000",
    })
    return data


def local_m8(settings=LOCAL):
    config, env = fixture()
    config["mandateMode"] = "LOCAL"
    refs = config["references"]
    for key in list(refs):
        if key.startswith(("rights", "authorizationRights")):
            del env[refs.pop(key)]
    env[refs["issuer"]] = ISSUER
    for key, value in settings.items():
        refs[key] = key.upper().replace(".", "_").replace("-", "_")
        env[refs[key]] = value
    return config, env


def proposed(plan, phase):
    return {m: rows[phase] for m, rows in plan["modules"].items()}


def projection(data, module):
    install = proposed(csv.prepare(data), "install")
    entry = dict(profile.csv_delivery(data, "install", install)[module], module=module)
    before = [csv.environment(k) + "=" + v for k, v in data["before"][module].items()]

    def check(previous=(), image=()):
        old = [*before, *previous]
        env = config_delta.changed_env(old, entry.get("configDelta", {}).get("env", []), old)
        return reviewed.check_csv_projection(entry, {"Env": env}, {"Env": list(image)})

    return check


class InstallationOptions(unittest.TestCase):
    def test_external_effective_settings(self):
        check = projection(export(), "onboarding")
        for key, value in (("mode", "LOCAL"), ("local.tenant", "foreign"),
                           ("local.probe", "kernel"), ("local.keycloak.scopes-attribute", "scopes")):
            name = csv.environment(AUTH + key)
            setting = name + "=" + value
            nested = {"ouf": {"authorization": {"analysisMandate": {key: value}}}}
            for source in (dict(previous=[setting]), dict(image=[setting]),
                           dict(previous=["SPRING_APPLICATION_JSON=" + json.dumps(nested)])):
                with self.subTest(key=key, source=source), self.assertRaisesRegex(contract.Held, "CSV_PROPERTY/"):
                    check(**source)
        mode = csv.environment(AUTH + "mode")
        check(previous=[mode + "=EXTERNAL"], image=[mode + "=LOCAL"])
        check(previous=[mode + "=LOCAL", "SPRING_APPLICATION_JSON=" + json.dumps({AUTH + "mode": "EXTERNAL"})])

    def test_catalog_off_effective_settings(self):
        for data in (export(), dict(export(), liveCatalog=False)):
            check = projection(data, "mcp")
            setting = TERMS + "=true"
            for source in (dict(previous=[setting]), dict(image=[setting]),
                           dict(image=["SPRING_APPLICATION_JSON=" + json.dumps({TERMS: True})]),
                           dict(previous=[setting, "SPRING_APPLICATION_JSON=" + json.dumps({TERMS: False})])):
                with self.subTest(source=source), self.assertRaisesRegex(contract.Held, "CSV_PROPERTY/" + TERMS):
                    check(**source)
            check(previous=[TERMS + "=false"], image=[setting])

    def test_default_after_live_rollback(self):
        data = dict(export(), liveCatalog=True)
        pair = (("semantic", LIVE), ("mcp", TERMS))
        for module, key in pair:
            data["properties"][module][key] = "true"
        plan = csv.prepare(data)
        del data["liveCatalog"]
        for module, key in pair:
            del data["properties"][module][key]
            old = data["before"][module]
            for phase in ("install", "activate", "rollback"):
                for row in plan["modules"][module][phase]:
                    if row["after"] is None:
                        del old[row["name"]]
                    else:
                        old[row["name"]] = row["after"]
            self.assertEqual(old[key], "false")
        for module, key in pair:
            bad = deepcopy(data)
            bad["before"][module][key] = "true"
            with self.subTest(module=module), self.assertRaises(csv.Mismatch):
                csv.prepare(bad)
            self.assertEqual(csv.prepare(data)["modules"][module]["install"], [])
        projection(data, "mcp")()

    def test_local_iam_file_conflicts(self):
        data = local_export()
        auth = data["properties"]["onboarding"]
        key = AUTH + "local.keycloak.secret-file"
        install = proposed(csv.prepare(data), "install")
        directories = [data["credentials"][role][field] for role in ("onboarding", "authorization")
                       for field in ("csvDirectory", "apiDirectory")]
        for path in (*directories, data["rowControlRoutes"]["path"], auth[csv.O + "ISSUER_PUBLIC_KEY"]):
            auth[key] = path
            with self.subTest(path=path), self.assertRaisesRegex(csv.Mismatch, re.escape(key)):
                csv.prepare(data)
            with self.subTest(delivery=path), self.assertRaisesRegex(csv.Mismatch, re.escape(key)):
                profile.csv_delivery(data, "install", install)

    def test_default_bytes(self):
        # SHA-256 of exact UTF-8 bytes at 2113fba2, preserving key order and final LF.
        def verify(obj, expected):
            self.assertEqual(sha256((json.dumps(obj, indent=2) + "\n").encode()).hexdigest(), expected)

        data = export()
        del data["udpReplicas"]  # Added by task 164. It changes the export hash, never the deltas.
        plan = csv.prepare(data)
        verify(plan, "9ca2fb59e8518e367507b597c22d85d85f5f3670ad9246d495aff3c5c0f19e03")
        for phase, pin in (
            ("install", "82446a8ece0a45adf97a8aaa0868ca7870e62dff399e130139ee86b0c6710d38"),
            ("rollback", "6417828c2741b20b3cc6c03a881169fe9dabdea2459f717d66935878d1dabbb3"),
        ):
            delivery = profile.csv_delivery(data, phase, proposed(plan, phase))
            for module in csv.A2_MODULES:
                # Required by the executor since task 153. The compiled values stay identical.
                self.assertEqual(delivery[module]["csvV2"].pop("mode"), "apply")
                self.assertEqual(delivery[module]["csvV2"].pop("source"), data)
            verify(delivery, pin)
        values, links = m8.resolve(*fixture())
        verify(m8.gateway(values, links["gateway"]),
               "d5ac393cae695d2b0130b46436b1050f5feeb84ad79b197cd180f5d11c5883a5")
        verify(m8.authorization(values, links["authorization"], False),
               "902e4ed4b7f7176c7fd282334633349bc693a4ec85bbdb7f4bb374917432e59b")
        verify(m8.mcp(values, False), "279efbcd489e2ccdfa03976ef2482f3c90f02ec4a062e8d9556e8fb9861131d7")
        self.assertEqual(csv.prepare(dict(data, mandateMode="EXTERNAL", liveCatalog=False)), plan)

    def test_local_compiler_and_csv(self):
        optional = {"local.probe": "kernel", "local.keycloak.scopes-attribute": "scopes"}
        for extra in ({}, optional):
            values, links = m8.resolve(*local_m8(LOCAL | extra))
            gateway = m8.gateway(values, links["gateway"])
            self.assertEqual(gateway["contract"], V3)
            self.assertNotIn("rights", gateway)
            self.assertEqual(gateway["localClock"], dict(mode="linux-adjtimex", maxErrorMs=1000))
            auth = m8.authorization(values, links["authorization"], False)
            self.assertIs(auth[AUTH + "enabled"], False)
            self.assertEqual(auth[AUTH + "mode"], "LOCAL")
            self.assertFalse(any("rights" in k for k in auth))
            for key, value in (LOCAL | extra).items():
                self.assertEqual(auth[AUTH + key], int(value) if value.isdecimal() else value)
            data = local_export()
            data["properties"]["onboarding"].update({AUTH + k: v for k, v in extra.items()})
            plan = csv.prepare(data)
            gw = csv.gateway_delivery(proposed(plan, "activate")["gateway"])
            self.assertEqual(next(r["after"] for r in gw if r["name"] == "localClock.maxErrorMs"), 1000)
            for phase in ("install", "rollback"):
                delivery = profile.csv_delivery(data, phase, proposed(plan, phase))
                expected = delivery["onboarding"]["csvV2"]["expected"]
                for key in ("mode", "rights-uri", "rights-ssl-bundle", *LOCAL, *optional):
                    self.assertIsNone(expected[csv.environment(AUTH + key)])

    def test_local_reconstruction_from_reference_bindings(self):
        # The existing publication journal reconstructs ENV by original reference name.
        config, env = local_m8()
        values, links = m8.resolve(config, env)
        restored = {ref: values[key] for key, ref in config["references"].items()}
        self.assertEqual(m8.resolve(config, restored), (values, links))

    def test_local_csv_rejects_bad_settings_before_projection(self):
        for key, value in (("local.keycloak.users-uri", ISSUER + "/other"),
                           ("local.keycloak.timeout-ms", "10001"), ("local.freshness-ms", 1),
                           ("local.keycloak.secret-file", "relative"), ("local.probe", "invalid value")):
            data = local_export()
            data["properties"]["onboarding"][AUTH + key] = value
            with self.subTest(key=key), self.assertRaises(csv.Mismatch) as exc:
                csv.prepare(data)
            self.assertEqual(str(exc.exception), AUTH + key)
        data = local_export()
        data["before"]["onboarding"][AUTH + "rights-uri"] = ISSUER
        with self.assertRaises(csv.Mismatch):
            csv.prepare(data)
        data = export()
        data["properties"]["onboarding"][AUTH + "local.probe"] = "kernel"
        with self.assertRaises(csv.Mismatch):
            csv.prepare(data)

    def test_incompatible_modes(self):
        for mode in ("EXTERNAL", None, True, "local"):
            config, env = local_m8()
            with self.assertRaises(ValueError):
                m8.resolve(dict(config, mandateMode=mode), env)
            with self.assertRaises(csv.Mismatch):
                csv.prepare(dict(local_export(), mandateMode=mode))
        for key in ("rightsUrl", "authorizationRightsUrl", "authorizationRightsSslBundle"):
            config, env = local_m8()
            config["references"][key] = "EXTRA"
            with self.assertRaises(ValueError):
                m8.resolve(config, dict(env, EXTRA="extra"))
        for module, key, value in (
            ("onboarding", AUTH + "rights-uri", ISSUER), ("onboarding", AUTH + "rights-ssl-bundle", "extra"),
            ("onboarding", AUTH + "mode", "EXTERNAL"), ("onboarding", AUTH + "local.tenant", "foreign"),
            ("gateway", "--analysis-batch-contract", "v2"), ("gateway", "contract", "v2"),
            ("gateway", "localClock.maxErrorMs", "2001"), ("gateway", "localClock.mode", "other"),
        ):
            data = local_export()
            data["properties"][module][key] = value
            with self.subTest(key=key), self.assertRaises(csv.Mismatch):
                csv.prepare(data)

    def test_settings(self):
        config, env = local_m8()
        m8.resolve(config, env)
        for key in LOCAL:
            bad = deepcopy(config)
            del bad["references"][key]
            with self.subTest(missing=key), self.assertRaises(ValueError):
                m8.resolve(bad, env)
        for key, values in {
            "tenant": ["x"*513, "two words"], "plan-client": ["test-mcp", "fixture-lookup"],
            "audience": ["two words"], "operator-role": ["x"*129, "!"], "revoke-scope": ["a b"],
            "probe": ["?"], "freshness-ms": ["0", "30001", "1999", "2.5"],
            "keycloak.realm": [".example", "else", "x"*129],
            "keycloak.token-uri": [ISSUER + suffix for suffix in ("/a/../b", "//b", "/a?", "/a#", "/%xx")],
            "keycloak.introspection-uri": [ISSUER + "/token", ISSUER.replace("issuer", "ISSUER") + "/token",
                                           ISSUER.replace("https", "http") + "/check"],
            "keycloak.users-uri": [ISSUER + "/user", ISSUER.replace("example", "other") + "/users"],
            "keycloak.client-id": ["test-mcp", "test-ths", "fixture-plan"],
            "keycloak.secret-file": ["relative", "/run/../lookup", "/test-mount/startKeyFile"],
            "keycloak.ssl-bundle": ["a b", "private-server"],
            "keycloak.tenant-attribute": ["actor"], "keycloak.actor-attribute": ["tenant"],
            "keycloak.scopes-attribute": ["actor", "tenant", "!"], "keycloak.tenant-claim": ["!"],
            "keycloak.timeout-ms": ["0", "10001"], "keycloak.max-bytes": ["511", "262145"],
        }.items():
            for value in values:
                with self.subTest(key=key, bad=value), self.assertRaises(ValueError):
                    m8.resolve(*local_m8(LOCAL | {"local." + key: value}))
        for key, value in (("thsClient", "test-mcp"), ("issuer", ISSUER + "/"),
                           ("issuer", ISSUER.replace("issuer", "issuer:0"))):
            with self.assertRaises(ValueError):
                m8.resolve(config, env | {config["references"][key]: value})
        for fresh, timeout, size in (("1", "1", "512"), ("30000", "10000", "262144")):
            m8.resolve(*local_m8(LOCAL | {"local.freshness-ms": fresh, "local.keycloak.timeout-ms": timeout,
                                         "local.keycloak.max-bytes": size}))

    def test_catalog_pair(self):
        for data in (export(), local_export()):
            data["liveCatalog"] = True
            pair = (("semantic", LIVE), ("mcp", TERMS))
            for module, key in pair:
                data["properties"][module][key] = "true"
            plan = csv.prepare(data)
            for module, key in pair:
                for phase, before, after in (("install", None, "false"), ("activate", "false", "true"),
                                             ("rollback", "true", "false")):
                    self.assertIn(dict(name=key, before=before, after=after), proposed(plan, phase)[module])
                for value in (None, "false", True):
                    bad = deepcopy(data)
                    if value is None:
                        del bad["properties"][module][key]
                    else:
                        bad["properties"][module][key] = value
                    with self.assertRaises(csv.Mismatch):
                        csv.prepare(bad)
            for module, key in pair:
                bad = proposed(deepcopy(plan), "install")
                bad[module] = [row for row in bad[module] if row["name"] != key]
                with self.assertRaises(csv.Mismatch):
                    profile.csv_delivery(data, "install", bad)
            csv.pre_apply(data, "activate", proposed(plan, "activate"))
            for invalid in ("true", 1, None, False):
                with self.assertRaises(csv.Mismatch):
                    csv.prepare(dict(data, liveCatalog=invalid))
            del data["liveCatalog"]
            with self.assertRaises(csv.Mismatch):
                csv.prepare(data)
