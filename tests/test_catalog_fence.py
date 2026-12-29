import json
from pathlib import Path
from urllib.parse import urlsplit
import re
import tempfile
import unittest
from unittest.mock import patch

from tools.ontopia_egress import fence as f

ROOT = Path(__file__).resolve().parents[1]
EXAMPLE = ROOT / "ops/catalog-egress.example.json"


def example():
    return json.loads(EXAMPLE.read_text(encoding="utf-8"))


def second(config):
    entry = dict(config["catalogs"][0], id="extra", name="Secondo",
                 baseUrl="https://catalogo.example/base", queryPath="/select",
                 graph="https://catalogo.example/graph", metadataPrefixes=[],
                 namespaces=["https://catalogo.example/vocab/"], authority="LOW", order=2)
    config["catalogs"].append(entry)
    return entry


def answer(*addresses, ttl=30):
    return {"addresses": addresses, "ttls": [ttl]}


class Fence(unittest.TestCase):
    def setUp(self):
        self.config = example()
        self.ip = str(f.ipaddress.IPv4Address((23 << 24) + 12345))

    def test_plan_is_offline_and_only_shows_catalog_sources(self):
        with patch.object(f, "run", side_effect=AssertionError), patch.object(
                f.dns, "resolve_type", side_effect=AssertionError):
            before = f.plan(self.config)
            second(self.config)
            after = f.plan(self.config)
        self.assertEqual(len(before["sources"]), 1)
        self.assertEqual(after["sources"]["extra"], "catalogo.example")
        self.assertNotIn("credential", json.dumps(after))

    def test_ambiguous_destinations(self):
        for url in ("http://catalogo.example", "https://a@catalogo.example",
                    "https://127.1", "https://[::1]", "https://catalogo.example:8443",
                    "https://catalogo.example?x", "https://a.example\\@b.example",
                    "https://catalogo.example\n", "https://*.example", "https://0x7f000001"):
            with self.subTest(url=url), self.assertRaises(ValueError):
                self.config = example()
                second(self.config)["baseUrl"] = url
                f.plan(self.config)
        for field in example()["catalogs"][0]:
            with self.subTest(field=field), self.assertRaises(ValueError):
                c = example()
                del c["catalogs"][0][field]
                f.plan(c)

    def test_no_injection_or_implicit_site_mode(self):
        for key, value in (("uplink", 'x"\nflush ruleset'), ("uplink", f.BRIDGE),
                           ("control", "none"), ("resolver", "a.example"),
                           ("image", "test:latest")):
            with self.subTest(key=key), self.assertRaises(ValueError):
                f.plan(dict(self.config, **{key: value}))
        for changes in ({"id": self.config["catalogs"][0]["id"]},
                        {"credentialFile": "inline"}, {"queryPath": "//a.example"}):
            second(c := example()).update(changes)
            with self.assertRaises(ValueError):
                f.plan(c)

    def test_reject_whole_mixed_answer(self):
        for bad in ("127.0.0.1", "10.0.0.1", "169.254.169.254", "100.64.0.1",
                    "224.0.0.1", "::ffff:7f00:1", "2001:db8::1", "192.0.2.1",
                    "192.168.1.1", "172.16.0.1", "240.0.0.1", "0.0.0.0"):
            with self.subTest(bad=bad), patch.object(
                    f.dns, "resolve_type", return_value=answer(self.ip, bad)):
                self.assertEqual(f.destinations(self.config)[0], {})
        self.config["exclude_cidrs"] = [self.ip + "/32"]
        with patch.object(f.dns, "resolve_type", return_value=answer(self.ip)):
            self.assertEqual(f.destinations(self.config)[0], {})

    def test_independent_expiry_and_sources(self):
        second(self.config)
        def resolve(resolver, port, name, kind, deadline, **kw):
            self.assertEqual((port, kind), (53, 1))
            if name == "catalogo.example":
                return answer(self.ip, ttl=6)
            raise f.dns.DNSDenied()
        with patch.object(f.dns, "resolve_type", side_effect=resolve):
            addresses, hosts, status = f.destinations(self.config)
        self.assertEqual(set(addresses), {self.ip})
        self.assertTrue(0 < addresses[self.ip] <= 6)
        self.assertIn(self.ip + " catalogo.example", hosts)
        self.assertEqual(status["extra"], "ok")
        self.assertIn("unavailable", status.values())
        for ttl in (0, 3600):
            with patch.object(f.dns, "resolve_type", return_value=answer(self.ip, ttl=ttl)):
                addresses = f.destinations(self.config)[0]
                self.assertEqual(bool(addresses), bool(ttl))
                self.assertLessEqual(addresses.get(self.ip, 0), 60)

    def test_rules_are_scoped_and_expiry_applies_to_established_connections(self):
        raw = f.rules(self.config, {self.ip: 7}, replace=True)
        self.assertNotIn("flush", raw)
        self.assertIn(self.ip + " timeout 7s", raw)
        self.assertIn("flags timeout", raw)
        self.assertIn("hook input", raw)
        self.assertIn("hook forward", raw)
        self.assertIn("ct status dnat drop", raw)
        self.assertIn("ip daddr @allowed tcp dport 443", raw)
        self.assertNotIn("dport 53", raw)
        self.assertNotIn("policy drop", raw)
        for line in raw.splitlines():
            if re.search(r"\b(drop|accept)$", line):
                self.assertIn('iifname "' + f.BRIDGE + '"', line)
                if "established" in line:
                    self.assertIn("ct direction reply", line)
        self.assertEqual(raw.count(f'iifname "{f.BRIDGE}" drop'), 2)

    def test_no_start_until_fence_active(self):
        with patch.object(f, "inspect_owned", return_value=False), patch.object(f, "install_rules",
                side_effect=RuntimeError), patch.object(f, "run") as run:
            with self.assertRaises(RuntimeError):
                f.refresh(self.config)
            run.assert_not_called()

    def test_site_control_required_before_start_without_nft(self):
        c = dict(self.config, control="site")
        with patch.object(f, "inspect_owned", return_value=False), patch.object(
                f, "run", side_effect=RuntimeError) as run, patch.object(f, "install_rules") as nft:
            with self.assertRaises(RuntimeError):
                f.refresh(c)
            self.assertEqual(run.call_count, 1)
            self.assertIn("check", run.call_args.args)
            nft.assert_not_called()

    def test_no_docker_boot_dependency(self):
        units = list((ROOT / "ops/systemd").glob("ouf-catalog-egress.*"))
        self.assertEqual(len(units), 2)
        data = "\n".join(p.read_text() for p in units)
        self.assertIn("OnUnitInactiveSec=", data)
        self.assertNotRegex(data, r"(?m)^(Before|Requires|RequiredBy|BindsTo|Wants)=")
        self.assertNotIn("docker.service", data)
        self.assertIn("--restart=no", f.create_args(self.config))
        self.assertIn("--cap-drop=ALL", f.create_args(self.config))

    def test_foreign_table_refused(self):
        with patch.object(f, "run", side_effect=[
                json.dumps({"nftables": [{"table": {"family":"inet", "name": f.TABLE}}]}),
                "table inet " + f.TABLE + " { }"]) as run:
            with self.assertRaises(RuntimeError):
                f.owned_table()
            self.assertEqual(run.call_count, 2)

    def test_update_only_touches_timed_set(self):
        with patch.object(f, "run") as run:
            f.update_set({self.ip: 5})
            first = run.call_args.kwargs["data"]
            f.update_set({})
            second_batch = run.call_args.kwargs["data"]
        self.assertIn(self.ip + " timeout 5s", first)
        self.assertEqual(second_batch.strip(), "flush set inet ouf_catalog allowed")
        self.assertTrue(first.startswith(second_batch))
        self.assertNotIn("delete", first)

    def test_refresh_order_and_docker_restart(self):
        events = []
        def record(*args, **kwargs):
            events.append(args)
        with tempfile.TemporaryDirectory() as temp, patch.object(
                f, "HOME", Path(temp)), patch.object(f, "inspect_owned", return_value=False), \
                patch.object(f, "install_rules", side_effect=record), \
                patch.object(f, "update_set", side_effect=record), \
                patch.object(f, "run", side_effect=record), \
                patch.object(f.dns, "resolve_type", side_effect=f.dns.DNSDenied):
            status = f.refresh(self.config)
            self.assertEqual(status["public"], "unavailable")
            self.assertEqual(events, [(self.config, {}), ({},), ("docker", "start", f.APP)])
            events.clear()
            with patch.object(f, "update_set", side_effect=RuntimeError):
                with self.assertRaises(RuntimeError):
                    f.refresh(self.config)
            self.assertNotIn(("docker", "start", f.APP), events)

    def test_apply_adds_entry_by_configuration_and_removes_in_order(self):
        events = []
        def record(*args, **kwargs):
            events.append(args)
            return ""
        with tempfile.TemporaryDirectory() as temp:
            home = Path(temp) / "opt"
            with patch.object(f, "HOME", home), patch.object(f, "UNITS", Path(temp)), \
                    patch.object(f, "resource", return_value={"owned": True}), \
                    patch.object(f, "owned_table", return_value="owned"), \
                    patch.object(f, "refresh"), patch.object(f, "run", side_effect=record):
                f.apply(self.config)
                entry = second(self.config)
                entry["credentialFile"] = "/run/secrets/test"
                f.apply(self.config)
                f.apply(self.config)
                data = json.loads((home / "catalogs.json").read_text())
                self.assertEqual(data["catalogs"][1], entry)
                self.assertEqual(set(data), {"catalogs", "tlsName"})
                self.assertEqual(f.plan(f.installed())["sources"]["extra"], "catalogo.example")
                creates = [cmd for cmd in events if cmd[:2] == ("docker", "create")]
                self.assertEqual([cmd[-1] for cmd in creates], [self.config["image"]] * 2)
                self.assertIn("dst=/run/secrets/test,readonly", " ".join(creates[-1]))
                events.clear()
                f.remove()
                self.assertFalse(home.exists())
                self.assertLess(events.index(("docker", "rm", "-f", f.APP)),
                                events.index(("nft", "delete", "table", "inet", f.TABLE)))
                events.clear()
                with patch.object(f, "resource", return_value=None):
                    f.remove()
                self.assertFalse(any(cmd[0] == "nft" for cmd in events))

    def test_unsafe_restart_or_secondary_network_refused(self):
        info = dict(network=f.NETWORK, image=self.config["image"], caps=["ALL"], privileged=False,
                    readonly=True, dns=[f.resolver(self.config)], networks={f.NETWORK: {}},
                    restart="no", running=True)
        for changes in ({"restart": "always"}, {"networks": {f.NETWORK: {}, "other": {}}}):
            with patch.object(f, "resource", side_effect=[True, dict(info, **changes)]):
                with self.assertRaises(RuntimeError):
                    f.inspect_owned(self.config)

    def test_site_success_is_independent_of_local_rules(self):
        with patch.object(f, "inspect_owned", return_value=False), patch.object(f, "run") as run, \
                patch.object(f, "owned_table", side_effect=AssertionError):
            f.refresh(dict(self.config, control="site"))
            self.assertEqual(run.call_args_list[0].args, (f.SITE, "check"))
            self.assertEqual(run.call_args_list[-1].args, ("docker", "start", f.APP))

    def test_active_sources_require_unexpired_kernel_element(self):
        second(self.config)
        sources = f.plan(self.config)["sources"]
        with tempfile.TemporaryDirectory() as temp, patch.object(f, "HOME", Path(temp)):
            (Path(temp) / "hosts").write_text(self.ip + " catalogo.example\n")
            for remaining in (500, 0):
                elem = dict(val=self.ip, timeout=1000, expires=remaining)
                answer = {"nftables": [{"set": {"elem": [{"elem": elem}]}}]}
                with patch.object(f, "run", return_value=json.dumps(answer)):
                    self.assertEqual(f.active_sources(sources),
                                     {"public": False, "extra": bool(remaining)})

    def test_readback_compares_with_the_kernel_text_recorded_at_install(self):
        printed = "table as nft prints it, ct status 0x20 drop"  # never equal to our source
        with tempfile.TemporaryDirectory() as temp, patch.object(f, "HOME", Path(temp)), \
                patch.object(f, "inspect_owned", return_value=True), patch.object(f, "run"), \
                patch.object(f, "active_sources", return_value={}), \
                patch.object(f, "owned_table", return_value=printed) as table:
            with self.assertRaises(RuntimeError):  # never installed by us
                f.verify(self.config)
            f.install_rules(self.config, {})
            f.verify(self.config)
            for text in (printed + "\naccept", ""):
                table.return_value = text
                with self.assertRaises(RuntimeError):
                    f.verify(self.config)
            table.return_value = printed
            with self.assertRaises(RuntimeError):
                f.verify(dict(self.config, uplink="other0"))

    def test_application_file_is_the_same_after_saving_and_reading_the_configuration(self):
        saved = json.loads(json.dumps(self.config, sort_keys=True))
        self.assertEqual(f.application_config(saved), f.application_config(self.config))

    def test_duplicate_keys_do_not_survive_import(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "test.json"
            path.write_text('{"control":"site",' + json.dumps(self.config)[1:])
            with self.assertRaises(ValueError):
                f.read(path)

    def test_unusable_catalog_rejected_before_removing_previous(self):
        for changes in ({"name": "a" * 101}, {"namespaces": []},
                        {"metadataPrefixes": ["x"]}, {"graph": "x" * 131072}):
            with self.subTest(field=next(iter(changes))), patch.object(f, "run") as run:
                c = example()
                c["catalogs"][0].update(changes)
                with self.assertRaises(ValueError):
                    f.plan(c)
                run.assert_not_called()

    def test_no_real_site_in_sources(self):
        paths = [*(ROOT / "tools/ontopia_egress").rglob("*.py"), Path(__file__),
                 ROOT / "tests/integration/catalog_fence.sh",
                 *(ROOT / "ops/systemd").glob("ouf-catalog-egress.*")]
        first = self.config["catalogs"][0]
        forbidden = [urlsplit(u).hostname for u in (
            first["baseUrl"], first["graph"], *first["namespaces"], *first["metadataPrefixes"])]
        for path in paths:
            raw = path.read_text(encoding="utf-8").lower()
            for host in forbidden:
                self.assertNotIn(host, raw)
            self.assertNotIn(first["queryPath"].lower(), raw)
            self.assertNotRegex(raw, r"\b[a-z0-9-]+\.(?:it|gov|com|net|org|eu)\b")


if __name__ == "__main__":
    unittest.main()
