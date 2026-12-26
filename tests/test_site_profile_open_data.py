"""Offline startup predicates from UDP OpenDataConfig/State/Signals and Gateway public_route/Lua."""
import copy
import json
import re
import unittest
from decimal import Decimal
from pathlib import Path
from urllib.parse import urlsplit

from site_profile_fixture import v1
from tools.site_profile import Invalid, validate
from tools.site_profile.schema import open_data_settings
from tools.site_profile.projections import _open_data_projection


class OpenData(unittest.TestCase):
    def setUp(self):
        path = Path(__file__).resolve().parents[1] / "profiles/row-model/open-data-settings.example.json"
        self.data = json.loads(path.read_bytes())["openData"]

    def test_required_one_at_a_time(self):
        data = open_data_settings(copy.deepcopy(self.data))
        for group in ("", "offices.data", "catalog", "limits", "switches", "national", "license"):
            parts = group.split(".") if group else []
            source = data
            for part in parts:
                source = source[part]
            for key in source:
                if not group and key not in self.data or key in ("roots", "maxWorkers", "draftHours"):
                    continue
                with self.subTest(group=group, key=key):
                    profile = v1()
                    target = profile["openData"] = copy.deepcopy(data)
                    for part in parts:
                        target = target[part]
                    del target[key]
                    with self.assertRaisesRegex(Invalid, key) as caught:
                        validate(profile)
                    self.assertTrue(caught.exception.hint)

    def test_bad_values(self):
        for path, value in [
                ("publisher", " \n"), ("catalog.title", "x\uffff"), ("catalog.description", "\x07"),
                ("offices", {"bad:key": self.data["offices"]["data"]}),
                ("language", "it"), ("license.uri", "https://x.invalid/a/../b"),
                ("license.type", "https://x.invalid/type"), ("license.typeLabel", "\t"),
                ("national.taxCode", "["), ("national.plate", "[Z-A]"), ("national.phone", "("),
                ("national.ibanLengths", {"XXX": 27}), ("national.ibanLengths", {"IT": 14}),
                ("national.ibanLengths", {"IT": 35}), ("themes", {"bad:code": "x"}),
                ("frequencies", {"X": "\n"}), ("fileStem", "a_b"),
                ("mcpPublicBaseUrl", "https://other.invalid/opendata"),
                ("udpPublicBaseUrl", "https://catalog.invalid/other"),
                ("limits.downloadsPerAddress", 9), ("limits.downloadsTotal", 4097),
                ("limits.downloadsPerAddress", 4097), ("limits.maxDurationSeconds", 86401),
                ("limits.maxHeldPercent", 101), ("limits.maxWorkers", 2**31),
                ("limits.editionIntervalSeconds", -1), ("limits.draftHours", 0),
                ("limits.concurrentDownloads", 0), ("limits.requestsPerMinute", True),
                ("limits.maxDurationSeconds", 0)]:
            data = open_data_settings(copy.deepcopy(self.data))
            parts = path.split(".")
            target = data
            for part in parts[:-1]:
                target = target[part]
            target[parts[-1]] = value
            with self.subTest(path=path), self.assertRaisesRegex(Invalid, path):
                open_data_settings(data)

    def test_planned_bindings(self):
        self.data.update(stableRowIds=True, switches=dict.fromkeys(self.data["switches"], True),
                         publisher="Città\nÈ", themes={"ECON": "Attività"}, fileStem="dati-2")
        self.data["limits"].update(downloadsPerAddress=4096, downloadsTotal=4096,
                                   maxDurationSeconds=86400, editionIntervalSeconds=0)
        bindings = _open_data_projection(open_data_settings(self.data))["bindings"]
        udp = bindings["ouf.udp.open-data"]
        self.assertTrue(udp["enabled"])
        base = udp["public-base-url"]
        self.assertEqual(base, bindings["MCP_OPEN_DATA_PUBLIC_BASE_URL"])
        for uri in (base, udp["license"]["uri"], udp["license"]["type"]):
            url = urlsplit(uri)
            self.assertTrue(url.scheme == "https" and url.hostname and not url.username)
            self.assertFalse(url.query or url.fragment or re.search(r"//|/\.\.?/", url.path))
        self.assertEqual(udp["organization"], "Città\nÈ")
        self.assertEqual(udp["themes"]["[ECON]"], "Attività")
        self.assertIn("[IRREG]", udp["frequencies"])
        self.assertRegex(udp["language"], r"^http://publications\.europa\.eu/resource/authority/language/[A-Z]{3}\Z")
        self.assertTrue(udp["license"]["type"].startswith("https://w3id.org/italia/controlled-vocabulary/licences/"))
        self.assertTrue(udp["offices"])
        for code, office in udp["offices"].items():
            self.assertRegex(code, r"^\[[A-Za-z0-9_-][A-Za-z0-9_.-]*\]\Z")
            self.assertRegex(office["email"], r"^[A-Za-z0-9._+-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+\Z")
            self.assertTrue(office["name"].strip())
        for text in [udp[k] for k in ("organization", "ipa", "tenant", "title", "description")] + [
                udp["license"]["name"], udp["license"]["type-label"]]:
            self.assertTrue(text.strip())
            self.assertNotRegex(text, r"[\x00-\x08\x0b\x0c\x0e-\x1f\ufffe\uffff]")
        self.assertTrue(0 <= Decimal(udp["hold-share"]) <= 1)
        self.assertRegex(udp["min-interval"], r"^\d+s\Z")
        for key in ("max-workers", "draft-hours", "max-downloads"):
            self.assertTrue(0 < udp[key] < 2**31)
        national = udp["national"]
        for key in ("tax-code", "plate", "phone"):
            re.compile(national[key].replace(r"\p{L}", "A-Za-z"))
        for code, length in national["iban-lengths"].items():
            self.assertRegex(code, r"^[A-Za-z]{2}\Z")
            self.assertTrue(15 <= length <= 34)
        prefix = bindings["OUF_GATEWAY_OPEN_DATA_PREFIX"]
        self.assertEqual(urlsplit(base).path, prefix)
        self.assertRegex(prefix, r"^(?:/[a-z0-9]+(?:-[a-z0-9]+)*)+\Z")
        self.assertNotIn(prefix.split("/")[1], {"api", "internal", "trusted-human", "mcp", "oauth2", "login"})
        self.assertRegex(udp["file-stem"], r"^[a-z0-9]+(?:-[a-z0-9]+)*\Z")
        self.assertEqual(udp["file-stem"], bindings["OUF_GATEWAY_OPEN_DATA_FILE_STEM"])
        quota = bindings["gateway.rateLimits.openData"]
        for key in ("count", "timeWindowSeconds"):
            self.assertIs(type(quota[key]), int)
            self.assertGreater(quota[key], 0)
        for key in ("downloadsPerAddress", "downloadsTotal", "maxDurationSeconds"):
            self.assertRegex(quota[key], r"^[1-9]\d*\Z")
            self.assertLessEqual(int(quota[key]), 86400 if key == "maxDurationSeconds" else 4096)
        self.assertLessEqual(int(quota["downloadsPerAddress"]), int(quota["downloadsTotal"]))
