"""D-131 inventory and routing denials, with native readers driven by fixtures."""

import importlib.util
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from tools.analysis_mandate_deploy import authority_absence as evidence
from tools.analysis_mandate_deploy import authority_inventory as inventory
from tools.analysis_mandate_deploy import authority_routes as routing
from tools.analysis_mandate_deploy.startup_references import Startup


def docker_row(name, role):
    return {
        "Id": ("a" if name == "listener" else "b") * 64,
        "Name": "/" + name,
        "Path": "python",
        "Args": ["/app/entrypoint.py", role],
        "Image": "sha256:" + "c" * 64,
        "Config": {"Image": "gateway-authority-image", "Env": []},
        "State": {"Running": False, "Status": "exited"},
    }


def descriptor(row, role):
    return {"role": role, "imageId": row["Image"],
            "commandSha256": inventory.digest([row["Path"], *row["Args"]])}


class InventoryTests(unittest.TestCase):
    def test_docker_lists_and_inspects_every_container_including_stopped(self):
        listener = docker_row("listener", "analysis-batch")
        authority = docker_row("inactive", "authority")
        all_ids = "\n".join((listener["Id"], authority["Id"])).encode("ascii")
        with patch.object(inventory, "command", side_effect=[all_ids, json.dumps([listener, authority]).encode(),
                                                            all_ids]) as native:
            self.assertEqual(inventory.container_inspects(), [listener, authority])
        self.assertIn("--all", native.call_args_list[0].args)
        self.assertIn(authority["Id"], native.call_args_list[1].args)
        self.assertEqual(inventory.role_for(listener), "analysis-batch")
        self.assertEqual(inventory.role_for(authority), "authority")
        with self.assertRaisesRegex(inventory.Denied, "CONTAINER_COVERAGE"):
            inventory.inspect_inventory({"containers": {"listener": descriptor(listener, "analysis-batch")}},
                                        [listener, authority])

    def test_mcp_image_without_dispatch_flag_cannot_be_classified_as_another_service(self):
        row = docker_row("replica", "other")
        row["Config"]["Image"] = "ouf-mcp-server:fixture"
        node = {"containers": {"replica": descriptor(row, "other")}}
        with self.assertRaisesRegex(inventory.Denied, "CONTAINER_ROLE_OR_COMMAND"):
            inventory.inspect_inventory(node, [row])
        node["containers"]["replica"]["role"] = "mcp"
        with self.assertRaisesRegex(inventory.Denied, "MCP_RUN_NOT_DISABLED"):
            inventory.inspect_inventory(node, [row])

    def test_stopped_authority_requires_actual_config_and_is_present_even_if_disabled(self):
        row = docker_row("inactive", "authority")
        row["Config"]["Env"] = ["OUF_ANALYSIS_CONFIG=/runtime/authority.json"]
        node = {"containers": {"inactive": descriptor(row, "authority")}}
        config = b'{"dispatchEnabled":false}'
        with patch.object(inventory, "mounted", return_value=config) as mounted:
            _, _, authorities = inventory.inspect_inventory(node, [row])
        mounted.assert_called_once_with(row, "/runtime/authority.json", readonly=True, since_start=True)
        self.assertEqual(authorities, {row["Id"]: inventory.sha(config)})
        with self.assertRaisesRegex(inventory.Denied, "D091_PRESENT_OR_RESTARTABLE"):
            evidence.absence_rows({"lab": {"startupAuthority": False, "authority": authorities}})

    def test_inactive_systemd_unit_follows_wrapper_and_environment_file(self):
        service = "private-restart.service"
        with tempfile.TemporaryDirectory() as root:
            launcher, env, config = (Path(root) / name for name in ("launch.sh", "runtime.env", "settings"))
            launcher.write_text("#!/bin/sh\ntrue\n", encoding="utf-8")
            env.write_text(f"OUF_ANALYSIS_CONFIG={config.as_posix()}\n", encoding="utf-8")
            config.write_text('{"dispatchEnabled":false}', encoding="utf-8")

            def systemctl(*args, **kwargs):
                if "list-unit-files" in args:
                    return (service + " disabled disabled\n").encode()
                if "list-units" in args:
                    return b""
                self.assertEqual(args[-1], service)
                return (f"Id={service}\nLoadState=loaded\nNeedDaemonReload=no\n"
                        f"ExecStart={{ argv[]=sh {launcher.as_posix()} ; ignore_errors=no ; pid=0 }}\n"
                        f"EnvironmentFiles={env.as_posix()} (ignore_errors=no)\n").encode()

            with patch.object(inventory, "command", side_effect=systemctl), \
                    patch.object(inventory, "persistent_files", return_value=[]):
                _, restartable = inventory.startup_inventory({"startupPaths": [], "a2Profiles": []})
                self.assertTrue(restartable)
                launcher.unlink()
                with self.assertRaisesRegex(inventory.Denied, "STARTUP_REFERENCE_UNRESOLVED"):
                    inventory.startup_inventory({"startupPaths": [], "a2Profiles": []})

    def test_walks_a2_module_references_and_binds_an_indirect_profile_by_digest(self):
        with tempfile.TemporaryDirectory() as root:
            owner, module, config = (Path(root) / name for name in ("owner.json", "module.json", "settings"))
            owner.write_text('{"modules":{"listener":"module.json"}}', encoding="utf-8")
            module.write_text(json.dumps({"schema": "ouf.module-release.v1", "install": {
                "env": [{"name": "OUF_ANALYSIS_BATCH_PROFILE", "value": "/inside/settings"}],
                "binds": [{"source": "settings", "target": "/inside/settings"}]}}), encoding="utf-8")
            config.write_text('{"runtime":true}', encoding="utf-8")
            node = {"startupPaths": [], "a2Profiles": [owner.as_posix()]}
            with patch.object(inventory, "systemd", return_value=[]), \
                    patch.object(inventory, "persistent_files", return_value=[]):
                pin, detected = inventory.startup_inventory(node)
                self.assertFalse(detected)
                config.write_text('{"dispatchEnabled":false}', encoding="utf-8")
                new_pin, detected = inventory.startup_inventory(node)
                self.assertTrue(detected)
                self.assertNotEqual(new_pin, pin)
                module.unlink()
                with self.assertRaisesRegex(inventory.Denied, "STARTUP_REFERENCE_UNRESOLVED"):
                    inventory.startup_inventory(node)


    @unittest.skipUnless(importlib.util.find_spec("yaml"), "requires PyYAML")
    def test_compose_environment_requires_its_platform_profile_to_resolve(self):
        with tempfile.TemporaryDirectory() as root:
            base = Path(root)
            for declaration in ("{OUF_PLATFORM_PROFILE: missing.json}", "[OUF_PLATFORM_PROFILE=missing.json]",
                                "[OUF_PLATFORM_PROFILE]", "{OUF_PLATFORM_PROFILE: null}"):
                with self.subTest(declaration=declaration):
                    raw = (f"services:\n  listener:\n    working_dir: /{base.name}\n"
                           f"    environment: {declaration}\n").encode()
                    with self.assertRaisesRegex(inventory.Denied, "STARTUP_REFERENCE_UNRESOLVED"):
                        Startup({}, set()).compose(raw, base)

    @unittest.skipUnless(importlib.util.find_spec("yaml"), "requires PyYAML")
    def test_compose_resolves_platform_profile_through_service_binds(self):
        with tempfile.TemporaryDirectory() as root:
            base = Path(root)
            config = base / "settings"
            config.mkdir()
            profile = config / "platform.json"
            profile.write_bytes(b'{"schema":"ouf.module-release.v1"}')
            for environment, volumes in (
                ({"OUF_PLATFORM_PROFILE": "/config/platform.json"},
                 ["./settings/platform.json:/config/platform.json:ro"]),
                (["OUF_PLATFORM_PROFILE=platform.json"], ["./settings:/config:ro"]),
                ({"OUF_PLATFORM_PROFILE": "./platform.json"},
                 ["./shadowed:/config:ro", {"type": "bind", "source": "./settings/platform.json",
                                            "target": "/config/platform.json", "read_only": True}]),
            ):
                with self.subTest(environment=environment, volumes=volumes):
                    raw = json.dumps({"services": {"listener": {
                        "working_dir": "/config", "environment": environment, "volumes": volumes,
                    }}}).encode()
                    startup = Startup({}, set())
                    startup.compose(raw, base)
                    self.assertEqual(startup.files, {str(profile.resolve()): inventory.sha(profile.read_bytes())})

    def test_runtime_changes_are_held_before_any_observation_is_returned(self):
        row = docker_row("listener", "analysis-batch")
        node = {"machineSha256": inventory.sha(b"machine"), "startupSha256": "a" * 64,
                "bundleSha256": "b" * 64, "bundlePaths": [], "apisix": {}}
        with patch.object(sys, "platform", "linux"), patch.object(inventory.os, "geteuid", create=True, return_value=0), \
                patch.object(inventory, "read", return_value=b"machine"), \
                patch.object(inventory, "command", return_value=b"inactive"), \
                patch.object(inventory, "container_inspects", return_value=[row]), \
                patch.object(inventory, "inspect_inventory", return_value=({}, {}, {})), \
                patch.object(inventory, "startup_inventory", return_value=("a" * 64, False)), \
                patch.object(inventory, "live_processes", return_value=False), \
                patch.object(routing, "routing_inventory", return_value={}), \
                patch.object(inventory, "docker_generation", side_effect=["1", "2"]):
            with self.assertRaisesRegex(inventory.Denied, "DOCKER_DRIFT"):
                inventory.collect_node(node)


class RoutingTests(unittest.TestCase):
    def collections(self):
        return {key: [] for key in routing.COLLECTIONS}

    def test_service_and_upstream_reference_is_resolved_and_dns_is_checked(self):
        routes = self.collections()
        routes["routes"].append({"id": "public", "service_id": "service"})
        routes["services"].append({"id": "service", "upstream_id": "upstream"})
        routes["upstreams"].append({"id": "upstream", "nodes": {"listener.internal:443": 1}})
        available = {"listener.internal": {("listener", "address-fixture")}}
        with patch.object(routing, "verify_dns") as dns:
            self.assertRegex(routing.resolve_routes(routes, available, {"localRoutes": [], "externalTargets": {}}, {}),
                             r"^[0-9a-f]{64}$")
        dns.assert_called_once_with({}, "listener.internal", {"address-fixture"})

    def test_dangling_route_unknown_target_and_dynamic_upstream_deny(self):
        routes = self.collections()
        spec = {"localRoutes": [], "externalTargets": {}}
        for route, reason in (
            ({"id": "public", "service_id": "missing"}, "APISIX_MISSING_SERVICE"),
            ({"id": "public", "upstream_id": "missing"}, "APISIX_MISSING_UPSTREAM"),
            ({"id": "public", "upstream": {"nodes": {"unknown.internal:443": 1}}}, "APISIX_UNRESOLVED_UPSTREAM"),
            ({"id": "public", "upstream": {"discovery_type": "dns"}}, "APISIX_DYNAMIC_UPSTREAM"),
            ({"id": "public"}, "APISIX_ROUTE_UNRESOLVED"),
        ):
            with self.subTest(reason=reason):
                routes["routes"] = [route]
                with self.assertRaisesRegex(inventory.Denied, reason):
                    routing.resolve_routes(routes, {}, spec, {})

    def test_inherited_traffic_split_resolves_destinations_and_never_counts_as_local(self):
        routes = self.collections()
        routes["routes"].append({"id": "public", "service_id": "service", "plugin_config_id": "plugins"})
        routes["services"].append({"id": "service"})
        plugin = {"traffic-split": {"rules": [{"weighted_upstreams": [{"upstream_id": "split", "weight": 1}]}]}}
        routes["plugin_configs"].append({"id": "plugins", "plugins": plugin})
        routes["upstreams"].append({"id": "split", "nodes": {"listener.internal:443": 1}})
        available = {"listener.internal": {("listener", "address-fixture")}}
        spec = {"localRoutes": [], "externalTargets": {}}
        with patch.object(routing, "verify_dns") as dns:
            routing.resolve_routes(routes, available, spec, {})
            dns.assert_called_once()
            with self.assertRaisesRegex(inventory.Denied, "APISIX_ROUTE_UNRESOLVED"):
                routing.resolve_routes(routes, available, spec | {"localRoutes": ["routes/public"]}, {})
            routes["upstreams"].clear()
            with self.assertRaisesRegex(inventory.Denied, "APISIX_MISSING_UPSTREAM"):
                routing.resolve_routes(routes, available, spec, {})

    def test_unknown_plugin_cannot_make_a_route_appear_local(self):
        routes = self.collections()
        routes["routes"].append({"id": "local"})
        spec = {"localRoutes": ["routes/local"], "externalTargets": {}}
        for collection in ("routes", "global_rules", "consumers"):
            with self.subTest(collection=collection):
                row = {"id": "rule", "username": "rule", "plugins": {"serverless-pre-function": {}}}
                routes[collection].append(row)
                with self.assertRaisesRegex(inventory.Denied, "APISIX_FORWARDING_UNRESOLVED"):
                    routing.resolve_routes(routes, {}, spec, {})
                routes[collection].pop()

    @unittest.skipUnless(importlib.util.find_spec("yaml"), "requires PyYAML")
    def test_yaml_failure_is_held_without_echoing_configuration(self):
        from contextlib import redirect_stdout, redirect_stderr
        from io import StringIO

        with patch.object(sys, "platform", "linux"), \
                patch.object(inventory.os, "geteuid", create=True, return_value=0), \
                patch.object(evidence, "private_path", side_effect=Path), \
                patch.object(evidence, "read", return_value=b"{}"), patch.object(evidence, "validate_node"), \
                patch.object(evidence, "collect_node", side_effect=lambda *a, **k:
                             routing.yaml_document(b"private-secret: [unclosed")), \
                redirect_stdout(StringIO()) as out, redirect_stderr(StringIO()) as err:
            self.assertEqual(evidence.main(["--review-node", "fixture"]), 2)
        self.assertEqual(json.loads(out.getvalue()), {"status": "HELD", "reason": "APISIX_YAML_INVALID"})
        self.assertEqual(err.getvalue(), "")

    def test_unreachable_admin_or_truncated_routes_are_denied(self):
        proxy = {"State": {"Running": True, "Pid": 1}}
        spec = {"adminKeyFile": "/private/key", "adminPort": 9180}
        payload = {name: json.dumps({"list": [], "total": int(name == "routes")}) for name in routing.COLLECTIONS}
        with patch.object(routing, "private_path", side_effect=Path), \
                patch.object(routing, "read", return_value=b"fixture"), \
                patch.object(routing, "command", return_value=json.dumps(payload).encode()) as command:
            with self.assertRaisesRegex(inventory.Denied, "APISIX_INCOMPLETE_LIST"):
                routing.admin_collections(spec, proxy)
            command.side_effect = subprocess.TimeoutExpired("private", 1)
            with self.assertRaises(subprocess.TimeoutExpired):
                routing.admin_collections(spec, proxy)


if __name__ == "__main__":
    unittest.main()
