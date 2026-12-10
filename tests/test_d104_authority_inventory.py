"""D-131 inventory and routing denials, with native readers driven by fixtures."""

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

    def test_installed_inactive_systemd_service_is_not_omitted_from_startup_inventory(self):
        service = "private-restart.service"
        def systemctl(*args, **kwargs):
            if "list-unit-files" in args:
                return (service + " disabled disabled\n").encode()
            if "list-units" in args:
                return b""
            self.assertEqual(args[-1], service)
            return (f"Id={service}\nLoadState=loaded\nNeedDaemonReload=no\n"
                    "ExecStart={ argv[]=/usr/bin/python /app/entrypoint.py authority ; pid=0 }\n").encode()

        with patch.object(inventory, "command", side_effect=systemctl), \
                patch.object(inventory, "persistent_files", return_value=[]):
            _, restartable = inventory.startup_inventory({"startupPaths": [], "a2Profiles": []})
        self.assertTrue(restartable)

    def test_persistent_start_and_applicable_a2_profile_detect_authority_without_container(self):
        with tempfile.TemporaryDirectory() as root:
            paths = [Path(root) / name for name in ("schedule", "a2-profile.json")]
            node = {"startupPaths": [str(paths[0])], "a2Profiles": [str(paths[1])]}
            with patch.object(inventory, "systemd", return_value=[]):
                for index, content in enumerate((
                    b"@reboot python /app/entrypoint.py authority",
                    b'{"modules":{"gateway-authority":{"dispatchEnabled":false}}}',
                )):
                    def read_scope(roots):
                        return original_reader(roots, defaults=())

                    for path in paths:
                        path.write_bytes(b"")
                    paths[index].write_bytes(content)
                    original_reader = inventory.persistent_files
                    with patch.object(inventory, "persistent_files", side_effect=read_scope):
                        _, detected = inventory.startup_inventory(node)
                    self.assertTrue(detected)
                paths[1].unlink()
                with self.assertRaisesRegex(inventory.Denied, "PERSISTENT_ROOT_MISSING"):
                    list(inventory.persistent_files([str(paths[1])], defaults=()))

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
